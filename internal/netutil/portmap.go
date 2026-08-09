package netutil

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/jackpal/gateway"
	natpmp "github.com/jackpal/go-nat-pmp"
)

// Mapping is an external UDP endpoint obtained from the user's own router.
type Mapping struct {
	External netip.AddrPort
	release  func()
}

// Release removes the port mapping from the router (best effort).
func (m *Mapping) Release() {
	if m != nil && m.release != nil {
		m.release()
	}
}

const mappingLease = 2 * time.Hour

// MapUDP asks the local gateway (UPnP IGD, then NAT-PMP) to forward an
// external UDP port to localPort on this machine. It returns the resulting
// public endpoint, or an error if the router refuses or supports neither
// protocol. No third-party servers are involved.
func MapUDP(ctx context.Context, localPort uint16) (*Mapping, error) {
	if m, err := mapUPnP(ctx, localPort); err == nil {
		return m, nil
	}
	if m, err := mapNATPMP(localPort); err == nil {
		return m, nil
	}
	return nil, fmt.Errorf("router does not offer UPnP or NAT-PMP port mapping")
}

func mapUPnP(ctx context.Context, localPort uint16) (*Mapping, error) {
	devices := discoverIGDs(ctx)
	if len(devices) == 0 {
		return nil, fmt.Errorf("no UPnP gateway found")
	}
	var lastErr error
	for _, d := range devices {
		extIPStr, err := d.ExternalIPAddress(ctx)
		if err != nil {
			lastErr = err
			continue
		}
		extIP, err := netip.ParseAddr(extIPStr)
		if err != nil || !usableWAN(extIP) {
			lastErr = fmt.Errorf("router reported unusable external IP %q", extIPStr)
			continue
		}
		localIP, err := localIPTowardGateway()
		if err != nil {
			lastErr = err
			continue
		}
		// Prefer the same external port, then a few nearby ones in case it
		// is already taken by another device.
		for i := 0; i < 5; i++ {
			extPort := localPort + uint16(i)
			if err := d.AddPortMapping(ctx, extPort, localIP.String(), localPort, "link", mappingLease); err != nil {
				lastErr = err
				continue
			}
			dev := d
			return &Mapping{
				External: netip.AddrPortFrom(extIP, extPort),
				release: func() {
					relCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					_ = dev.DeletePortMapping(relCtx, extPort)
				},
			}, nil
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("gateway declined to map a port")
	}
	return nil, lastErr
}

func mapNATPMP(localPort uint16) (*Mapping, error) {
	gwIP, err := gateway.DiscoverGateway()
	if err != nil {
		return nil, err
	}
	client := natpmp.NewClientWithTimeout(gwIP, 2*time.Second)
	extResp, err := client.GetExternalAddress()
	if err != nil {
		return nil, err
	}
	extIP := netip.AddrFrom4(extResp.ExternalIPAddress)
	if !usableWAN(extIP) {
		return nil, fmt.Errorf("router external IP %s is not publicly routable (CGNAT)", extIP)
	}
	mapResp, err := client.AddPortMapping("udp", int(localPort), int(localPort), int(mappingLease.Seconds()))
	if err != nil {
		return nil, err
	}
	extPort := mapResp.MappedExternalPort
	return &Mapping{
		External: netip.AddrPortFrom(extIP, extPort),
		release:  func() { _, _ = client.AddPortMapping("udp", int(localPort), 0, 0) },
	}, nil
}

// localIPTowardGateway finds the local source IP used to reach the gateway,
// which is the address the router must forward mapped traffic to.
func localIPTowardGateway() (netip.Addr, error) {
	gwIP, err := gateway.DiscoverGateway()
	if err != nil {
		return netip.Addr{}, err
	}
	conn, err := net.Dial("udp4", net.JoinHostPort(gwIP.String(), "9"))
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
}

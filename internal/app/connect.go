package app

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/cachy/link/internal/netutil"
	"github.com/cachy/link/internal/pairing"
	"github.com/cachy/link/internal/peers"
	"github.com/cachy/link/internal/proto"
	"github.com/cachy/link/internal/transport"
)

// dialTimeout bounds one round of connection attempts.
const dialTimeout = 10 * time.Second

// punchWindow is how long we keep hole punching before giving up.
const punchWindow = 90 * time.Second

// endpoints owns the UDP socket and any router mapping behind an attempt.
type endpoints struct {
	sock    *transport.Socket
	mapping *netutil.Mapping
	list    []netip.AddrPort
}

// DefaultPort is where a link service listens unless told otherwise. A fixed
// port is what makes a saved address survive a restart.
const DefaultPort = 41497

// openEndpoints binds the UDP socket. Port 0 picks a free one, which suits a
// short-lived client; a service passes DefaultPort so peers can find it again.
func openEndpoints(port uint16) (*endpoints, error) {
	sock, err := transport.NewSocket(port)
	if err != nil {
		if port == 0 {
			return nil, err
		}
		return nil, fmt.Errorf("cannot listen on port %d: %w\n\n"+
			"Something else is using it. Choose another with --port, or stop the other program.", port, err)
	}
	return &endpoints{sock: sock}, nil
}

func (e *endpoints) Close() {
	if e == nil {
		return
	}
	e.mapping.Release()
	if e.sock != nil {
		e.sock.Close()
	}
}

// gather collects every address a peer could reach us on, best first: an
// address the user told us about, then a router-mapped public endpoint, else
// a guessed one, then LAN addresses. Talking to the router costs seconds, so
// the connecting side only does this once a direct dial has already failed.
func (e *endpoints) gather(ctx context.Context, ui UI, advertise string) error {
	if len(e.list) > 0 {
		return nil
	}
	port := e.sock.Port()

	// An address given by the user comes first and is trusted: they know
	// about the port forward they set up, and nothing else can discover it.
	if advertise != "" {
		public, err := resolveAdvertised(advertise, port)
		if err != nil {
			return err
		}
		e.list = append(e.list, public...)
		ui.Logf("advertising %s", DescribeEndpoints(public))
	}

	mapCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	if mapping, err := netutil.MapUDP(mapCtx, port); err == nil {
		e.mapping = mapping
		e.list = append(e.list, mapping.External)
		ui.Logf("public endpoint via router mapping: %s", mapping.External)
	} else {
		ui.Logf("router port mapping unavailable (%v)", err)
		if ip, err := netutil.ExternalIP(mapCtx); err == nil {
			guess := netip.AddrPortFrom(ip, port)
			e.list = append(e.list, guess)
			ui.Logf("public endpoint guess (needs hole punch): %s", guess)
		} else {
			ui.Logf("no public endpoint: %v", err)
		}
	}
	for _, a := range netutil.LocalAddrs() {
		e.list = append(e.list, netip.AddrPortFrom(a, port))
	}
	if len(e.list) == 0 {
		return fmt.Errorf("no usable network addresses found")
	}
	return nil
}

// resolveAdvertised turns a user-supplied "host", "host:port" or "ip:port"
// into addresses peers can save.
//
// A name is resolved now rather than stored, because a peer receives plain
// addresses; a dynamic DNS name is therefore picked up afresh each time the
// service starts.
func resolveAdvertised(advertise string, defaultPort uint16) ([]netip.AddrPort, error) {
	host, portText, err := net.SplitHostPort(advertise)
	if err != nil {
		// No port given: reuse the one we listen on, which is what a
		// straightforward port forward would use.
		host, portText = advertise, strconv.Itoa(int(defaultPort))
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("bad port in --advertise %q", advertise)
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.AddrPort{netip.AddrPortFrom(addr, uint16(port))}, nil
	}

	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, fmt.Errorf("cannot resolve --advertise %q: %w", advertise, err)
	}
	var out []netip.AddrPort
	for _, ip := range ips {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, netip.AddrPortFrom(addr.Unmap(), uint16(port)))
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--advertise %q resolved to no usable address", advertise)
	}
	return out, nil
}

// Target describes what to connect to: either a saved device, or a code.
type Target struct {
	// Peer is set when the target names a device we already paired with.
	Peer *peers.Peer
	// Code is set when the target is a fresh pairing code.
	Code *pairing.Code
}

// Describe names the target for display.
func (t Target) Describe() string {
	if t.Peer != nil {
		return fmt.Sprintf("%s (%s)", t.Peer.Name, t.Peer.Fingerprint())
	}
	return "a new device"
}

// ResolveTarget interprets a user-supplied string as either a saved device
// name or a pairing code. Saved devices win, so a device name never has to be
// escaped.
func (a *App) ResolveTarget(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, fmt.Errorf("no device or code given")
	}
	if p, ok := a.peers.Get(s); ok {
		return Target{Peer: p}, nil
	}
	code, err := pairing.Parse(s)
	if err != nil {
		if known := a.PeerNames(); len(known) > 0 {
			return Target{}, fmt.Errorf("%w\n\nknown devices: %s", err, strings.Join(known, ", "))
		}
		return Target{}, err
	}
	return Target{Code: code}, nil
}

// PeerNames lists remembered device names.
func (a *App) PeerNames() []string {
	list := a.peers.List()
	names := make([]string, 0, len(list))
	for _, p := range list {
		names = append(names, p.Name)
	}
	return names
}

// Connect reaches the target and returns an authenticated link. The caller
// must Close the result.
func (a *App) Connect(ctx context.Context, t Target) (*Link, error) {
	// A connecting client does not need a predictable port.
	e, err := openEndpoints(0)
	if err != nil {
		return nil, err
	}

	var (
		targets []netip.AddrPort
		auth    = &transport.Auth{Identity: a.id}
	)
	switch {
	case t.Peer != nil:
		targets = t.Peer.Endpoints
		auth.Expect = ed25519.PublicKey(t.Peer.Key)
		a.ui.Logf("connecting to saved device %s", t.Describe())
		if len(targets) == 0 {
			e.Close()
			return nil, fmt.Errorf("no saved address for %q; run \"link host\" on it and pair with its code", t.Peer.Name)
		}
	case t.Code != nil:
		targets = t.Code.Endpoints
		auth.Secret = &t.Code.Secret
		// A code is spent once a device has used it, after which the host
		// stops proving it and instead recognises us by key. Our side has
		// to be willing to do the same, or a second command with the same
		// code fails even though both machines already trust each other.
		auth.Accept = a.knownPeer
	default:
		e.Close()
		return nil, fmt.Errorf("nothing to connect to")
	}

	sess, err := a.dial(ctx, e, targets, auth, t.Code)
	if err != nil {
		e.Close()
		return nil, err
	}
	a.ui.Logf("connected to %s", sess.RemoteAddr())

	// Remember where to find it next time. What the peer says about itself
	// is authoritative and current; the address that just worked comes
	// first, then the rest as fallbacks.
	a.remember(sess, mergeEndpoints(sess.RemoteAddr(), sess.Peer().Endpoints, targets))

	return &Link{app: a, sess: sess, endpoints: e}, nil
}

// dial races the candidate endpoints, then falls back to hole punching, for
// which the user must carry a reply code back to the host.
func (a *App) dial(ctx context.Context, e *endpoints, targets []netip.AddrPort, auth *transport.Auth, code *pairing.Code) (*proto.Session, error) {
	a.ui.Logf("trying %d endpoint(s): %s", len(targets), DescribeEndpoints(targets))

	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	conn, err := e.sock.Dial(dialCtx, targets, auth)
	cancel()
	if err == nil {
		return proto.NewSession(conn), nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// Reaching the peer and being turned away is not a connectivity
	// problem, and hole punching cannot help: the path already works.
	var authErr *transport.AuthError
	if errors.As(err, &authErr) {
		return nil, describeRefusal(authErr, a.PeerNames())
	}

	// This applies whichever way we got here. A device one hop away that
	// will not answer is never a NAT problem, and the advice for it is
	// completely different from the advice for a device that has moved.
	sameNetwork := localTargets(targets)
	if len(sameNetwork) > 0 {
		a.ui.Logf("could not reach %s, which is on this same network.", DescribeEndpoints(sameNetwork))
		a.ui.Logf("Nothing is answering there. NAT is not involved one hop away, so check:")
		a.ui.Logf("  1. is it running?           on that machine: link status")
		a.ui.Logf("  2. is its port open?        allow UDP %s inbound", localPorts(sameNetwork))
		a.ui.Logf("     Windows services run as LocalSystem and cannot raise the firewall")
		a.ui.Logf("     prompt. link adds the rule itself on every start, so updating and")
		a.ui.Logf("     restarting the service there is usually enough.")
	}

	if code == nil {
		// Reconnecting to a saved device: with no code there is nothing to
		// hole-punch with, because the peer cannot learn where we are.
		if len(sameNetwork) > 0 {
			return nil, fmt.Errorf("%s is on this network but is not answering; see above", DescribeEndpoints(sameNetwork))
		}
		if unreachableFromHere(targets) {
			return nil, fmt.Errorf(`cannot reach that device from this network.

Every address saved for it is private (%s), which only means something on its
own network, and this machine is somewhere else now.

To reach it from anywhere it needs an address that works from anywhere:
  - forward a UDP port on its router to it, or
  - a router that supports UPnP or NAT-PMP, which link uses automatically

Once it has one, pair again and the new address is saved.`,
				DescribeEndpoints(targets))
		}
		return nil, fmt.Errorf(`could not reach that device at its saved address (%s): %w

Its address has probably changed. Run "link pair" on it and use that code from
here; the saved identity is reused, not replaced.`,
			DescribeEndpoints(targets), err)
	}

	// Only now do we need our own endpoints: the host must punch back
	// toward us, so the user carries our reply code to it.
	a.ui.Logf("direct dial failed; attempting NAT hole punch")
	if err := e.gather(ctx, a.ui, ""); err != nil {
		return nil, err
	}
	a.ui.ShowCode(CodeDisplay{
		Title: "Enter this reply code on the hosting device:",
		Code:  &pairing.Code{Secret: code.Secret, Endpoints: e.list},
	})

	punchCtx, stopPunch := context.WithCancel(ctx)
	defer stopPunch()
	deadline := time.Now().Add(punchWindow)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		e.sock.Punch(punchCtx, targets)
		attemptCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
		conn, err = e.sock.Dial(attemptCtx, targets, auth)
		cancel()
		if err == nil {
			return proto.NewSession(conn), nil
		}
	}
	return nil, ErrNoDirectPath
}

// knownPeer authorises a device this machine has already paired with.
func (a *App) knownPeer(pub ed25519.PublicKey) bool {
	_, known := a.peers.ByKey(pub)
	return known
}

// ErrNoDirectPath is returned when no path between the devices exists, which
// is the one situation this design genuinely cannot solve.
var ErrNoDirectPath = fmt.Errorf(`could not establish a direct connection.

Likely cause: both devices are behind NATs that cannot be traversed
(CGNAT on both sides, or symmetric NAT). With no third-party relay, this
case has no workaround. Options:
  - forward a UDP port manually on one router, then retry
  - put both devices on one network (same LAN, or one device's hotspot)`)

// remember saves the connected device and reports what happened.
func (a *App) remember(sess *proto.Session, hints []netip.AddrPort) {
	info := sess.Peer()
	if len(info.Key) == 0 {
		return
	}
	peer, err := a.peers.Remember(info.Key, info.Name, hints)
	if err != nil {
		a.ui.Logf("warning: could not save this device: %v", err)
		return
	}
	if info.PairedByCode {
		a.ui.Logf("paired with %q (%s) and saved; next time just: link connect %s",
			peer.Name, peer.Fingerprint(), peer.Name)
	} else {
		a.ui.Logf("recognised %q (%s)", peer.Name, peer.Fingerprint())
	}
}

// mergeEndpoints builds the address list to save: the one that just worked,
// then everything the peer advertised, then whatever else we tried.
func mergeEndpoints(working string, advertised, tried []netip.AddrPort) []netip.AddrPort {
	var out []netip.AddrPort
	seen := map[netip.AddrPort]bool{}
	add := func(ep netip.AddrPort) {
		if ep.IsValid() && !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	if got, err := netip.ParseAddrPort(working); err == nil {
		add(got)
	}
	for _, ep := range advertised {
		add(ep)
	}
	for _, ep := range tried {
		add(ep)
	}
	return out
}

// unreachableFromHere explains a failure to reach a saved device when every
// address we have for it is private, which means nothing outside its network.
func unreachableFromHere(targets []netip.AddrPort) bool {
	for _, ep := range targets {
		if !ep.Addr().IsPrivate() || netutil.OnSameNetwork(ep.Addr()) {
			return false
		}
	}
	return len(targets) > 0
}

// localTargets returns the candidates that sit on a network this machine is
// attached to.
func localTargets(targets []netip.AddrPort) []netip.AddrPort {
	var out []netip.AddrPort
	for _, ep := range targets {
		if netutil.OnSameNetwork(ep.Addr()) {
			out = append(out, ep)
		}
	}
	return out
}

// describeRefusal explains a rejected connection, which almost always means
// a pairing code that has already been used.
func describeRefusal(err *transport.AuthError, known []string) error {
	msg := fmt.Sprintf(`%s

The connection worked; the two devices would not accept each other.

A pairing code is good for one device. If you have already paired, use the
device name from now on rather than the code:`, err.Error())
	if len(known) > 0 {
		msg += "\n\n  link connect " + known[0] + "\n\nknown devices: " + strings.Join(known, ", ")
	} else {
		msg += "\n\nRun \"link pair\" on the other machine for a fresh code."
	}
	return fmt.Errorf("%s", msg)
}

// localPorts lists the ports of the given endpoints, for a firewall rule.
func localPorts(eps []netip.AddrPort) string {
	seen := map[uint16]bool{}
	var parts []string
	for _, ep := range eps {
		if !seen[ep.Port()] {
			seen[ep.Port()] = true
			parts = append(parts, strconv.Itoa(int(ep.Port())))
		}
	}
	return strings.Join(parts, ", ")
}

// DescribeEndpoints renders addresses for humans, so a user can see where
// link is actually going and match it against firewall rules.
func DescribeEndpoints(eps []netip.AddrPort) string {
	if len(eps) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(eps))
	for _, ep := range eps {
		parts = append(parts, ep.String())
	}
	return strings.Join(parts, ", ")
}

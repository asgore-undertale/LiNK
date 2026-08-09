package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	"github.com/cachy/link/internal/identity"
	"github.com/cachy/link/internal/pairing"
)

// testIdentity builds an in-memory identity so tests never touch the user's
// real config directory.
func testIdentity(t *testing.T, name string) *identity.Identity {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &identity.Identity{Name: name, Private: priv}
}

func newTestSocket(t *testing.T) *Socket {
	t.Helper()
	s, err := NewSocket(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// TestAuthByCode covers first-time pairing: a peer with the wrong secret is
// rejected while the host keeps listening, and the right one gets through.
func TestAuthByCode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	server := newTestSocket(t)
	ep := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server.Port())
	code, err := pairing.NewCode([]netip.AddrPort{ep})
	if err != nil {
		t.Fatal(err)
	}

	hostID := testIdentity(t, "host")
	serveDone := make(chan *Conn, 1)
	serveErr := make(chan error, 1)
	go func() {
		c, err := server.Serve(ctx, &Auth{Identity: hostID, Secret: &code.Secret})
		if err != nil {
			serveErr <- err
			return
		}
		serveDone <- c
	}()

	// Wrong secret must be rejected.
	wrongSecret := code.Secret
	wrongSecret[0] ^= 0xff
	attacker := newTestSocket(t)
	badCtx, badCancel := context.WithTimeout(ctx, 5*time.Second)
	_, err = attacker.Dial(badCtx, code.Endpoints, &Auth{
		Identity: testIdentity(t, "attacker"),
		Secret:   &wrongSecret,
	})
	badCancel()
	if err == nil {
		t.Fatal("dial with the wrong secret succeeded")
	}

	// Correct secret must still work afterwards.
	clientID := testIdentity(t, "client")
	client := newTestSocket(t)
	conn, err := client.Dial(ctx, code.Endpoints, &Auth{Identity: clientID, Secret: &code.Secret})
	if err != nil {
		t.Fatalf("dial with the correct secret failed: %v", err)
	}
	defer conn.QUIC.CloseWithError(0, "")

	select {
	case err := <-serveErr:
		t.Fatalf("serve failed: %v", err)
	case hostConn := <-serveDone:
		defer hostConn.QUIC.CloseWithError(0, "")
		if !hostConn.PairedByCode || !conn.PairedByCode {
			t.Error("connection should be marked as paired by code")
		}
		if !hostConn.PeerKey.Equal(clientID.Public()) {
			t.Error("host learned the wrong client key")
		}
		if !conn.PeerKey.Equal(hostID.Public()) {
			t.Error("client learned the wrong host key")
		}
		if hostConn.PeerName != "client" {
			t.Errorf("host saw peer name %q, want %q", hostConn.PeerName, "client")
		}
	}
}

// TestAuthByIdentity covers reconnecting without a code: the host accepts a
// key it knows, and rejects one it does not.
func TestAuthByIdentity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	server := newTestSocket(t)
	ep := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server.Port())
	targets := []netip.AddrPort{ep}

	hostID := testIdentity(t, "host")
	clientID := testIdentity(t, "client")
	strangerID := testIdentity(t, "stranger")

	// The host knows only the client's key. No pairing secret at all.
	hostAuth := &Auth{
		Identity: hostID,
		Accept:   func(pub ed25519.PublicKey) bool { return pub.Equal(clientID.Public()) },
	}
	serveDone := make(chan *Conn, 1)
	go func() {
		c, err := server.Serve(ctx, hostAuth)
		if err == nil {
			serveDone <- c
		}
	}()

	// An unknown device must be turned away.
	stranger := newTestSocket(t)
	badCtx, badCancel := context.WithTimeout(ctx, 5*time.Second)
	_, err := stranger.Dial(badCtx, targets, &Auth{
		Identity: strangerID,
		Expect:   hostID.Public(),
	})
	badCancel()
	if err == nil {
		t.Fatal("an unknown device was allowed in")
	}

	// The known device connects with no code.
	client := newTestSocket(t)
	conn, err := client.Dial(ctx, targets, &Auth{Identity: clientID, Expect: hostID.Public()})
	if err != nil {
		t.Fatalf("known device could not reconnect: %v", err)
	}
	defer conn.QUIC.CloseWithError(0, "")
	if conn.PairedByCode {
		t.Error("reconnection should not be marked as a fresh pairing")
	}

	select {
	case hostConn := <-serveDone:
		defer hostConn.QUIC.CloseWithError(0, "")
	case <-time.After(10 * time.Second):
		t.Fatal("host never completed the handshake")
	}
}

// TestExpectWrongHostKey is the defence against connecting to an impostor
// sitting at the address we saved for a known device.
func TestExpectWrongHostKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	server := newTestSocket(t)
	ep := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server.Port())

	impostorID := testIdentity(t, "impostor")
	clientID := testIdentity(t, "client")
	expectedID := testIdentity(t, "the-real-host")

	go func() {
		_, _ = server.Serve(ctx, &Auth{
			Identity: impostorID,
			Accept:   func(ed25519.PublicKey) bool { return true },
		})
	}()

	dialCtx, dialCancel := context.WithTimeout(ctx, 8*time.Second)
	defer dialCancel()
	_, err := server.Dial(dialCtx, []netip.AddrPort{ep}, &Auth{
		Identity: clientID,
		Expect:   expectedID.Public(),
	})
	if err == nil {
		t.Fatal("client accepted a host whose key did not match the saved one")
	}
}

// TestRefusesToPairWithItself guards against a device saving itself as a
// peer. It happens whenever both ends run on one machine, and produces an
// entry that can never be connected to.
func TestRefusesToPairWithItself(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sock := newTestSocket(t)
	ep := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), sock.Port())
	code, err := pairing.NewCode([]netip.AddrPort{ep})
	if err != nil {
		t.Fatal(err)
	}

	// The same identity on both ends, which is what one machine dialling
	// itself looks like.
	me := testIdentity(t, "cachyos")
	go func() {
		_, _ = sock.Serve(ctx, &Auth{Identity: me, Secret: &code.Secret})
	}()

	dialCtx, dialCancel := context.WithTimeout(ctx, 8*time.Second)
	defer dialCancel()
	_, err = sock.Dial(dialCtx, code.Endpoints, &Auth{Identity: me, Secret: &code.Secret})
	if err == nil {
		t.Fatal("a device paired with itself")
	}
}

// TestFixedPortIsHonoured underpins reconnecting by name: a saved address is
// only useful if the host comes back on the same port.
func TestFixedPortIsHonoured(t *testing.T) {
	// Find a free port by taking one and releasing it.
	probe, err := NewSocket(0)
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Port()
	probe.Close()

	first, err := NewSocket(port)
	if err != nil {
		t.Skipf("port %d became unavailable: %v", port, err)
	}
	if first.Port() != port {
		t.Fatalf("asked for port %d, got %d", port, first.Port())
	}
	first.Close()

	// Restarting must land on the same port, which is the whole point.
	second, err := NewSocket(port)
	if err != nil {
		t.Fatalf("could not rebind port %d after a restart: %v", port, err)
	}
	defer second.Close()
	if second.Port() != port {
		t.Fatalf("after restart got port %d, want %d", second.Port(), port)
	}
}

// TestPortZeroIsEphemeral keeps the client side free to use any port.
func TestPortZeroIsEphemeral(t *testing.T) {
	a, err := NewSocket(0)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := NewSocket(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if a.Port() == b.Port() {
		t.Fatal("two ephemeral sockets got the same port")
	}
}

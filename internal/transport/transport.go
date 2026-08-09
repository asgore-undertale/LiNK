// Package transport establishes the encrypted QUIC connection between the
// two paired devices.
//
// Authentication is always mutual, and always bound to the TLS key exporter
// of the connection at hand, so no proof can be replayed onto another
// connection. Two credentials are accepted: the one-time pairing secret from
// a code, and the long-term identity keys the devices saved when they first
// paired. See auth.go.
package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	alpn          = "link/1"
	exporterLabel = "EXPORTER-link-auth"
	authTimeout   = 10 * time.Second
)

// Conn is an authenticated link between the two devices.
type Conn struct {
	QUIC *quic.Conn
	// Control is the stream used for the auth handshake; it stays open
	// afterwards to carry session control messages such as the close
	// handshake.
	Control *quic.Stream
	// IsHost reports whether this side accepted (rather than initiated) the
	// connection. Exactly one side is the host, which breaks ties during
	// shutdown.
	IsHost bool
	// PeerKey is the peer's long-term identity key, proven during the
	// handshake. This is what identifies the device across sessions.
	PeerKey ed25519.PublicKey
	// PeerName is the display name the peer suggested. It is cosmetic and
	// must never be used for authorisation.
	PeerName string
	// PairedByCode reports that this connection was authorised by the
	// pairing secret rather than a saved identity, meaning the devices have
	// just met and should remember each other.
	PairedByCode bool
	// PeerEndpoints are the addresses the peer says it is reachable at,
	// for reaching it again later.
	PeerEndpoints []netip.AddrPort
}

// Socket wraps the single UDP socket used for everything: hole punching and
// QUIC, which must share the same port for the punched NAT mapping to apply.
type Socket struct {
	UDP *net.UDPConn
	tr  *quic.Transport

	lnMu sync.Mutex
	ln   *quic.Listener
}

// NewSocket opens a UDP socket on the given port. Port 0 picks a free one.
//
// A long-running host wants a fixed port: the address a peer saved has to
// keep working across restarts, and an ephemeral port changes every time,
// which silently breaks reconnecting by name.
func NewSocket(port uint16) (*Socket, error) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, err
	}
	return &Socket{UDP: udp, tr: &quic.Transport{Conn: udp}}, nil
}

// Port returns the local UDP port.
func (s *Socket) Port() uint16 {
	return uint16(s.UDP.LocalAddr().(*net.UDPAddr).Port)
}

func (s *Socket) Close() error {
	s.lnMu.Lock()
	if s.ln != nil {
		_ = s.ln.Close()
		s.ln = nil
	}
	s.lnMu.Unlock()
	_ = s.tr.Close()
	return s.UDP.Close()
}

// Punch fires small garbage datagrams at each endpoint to open outbound NAT
// mappings toward the peer. Receivers drop them (not valid QUIC packets).
func (s *Socket) Punch(ctx context.Context, endpoints []netip.AddrPort) {
	go func() {
		payload := []byte{0}
		for i := 0; i < 10; i++ {
			for _, ep := range endpoints {
				_, _ = s.UDP.WriteToUDP(payload, net.UDPAddrFromAddrPort(ep))
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(300 * time.Millisecond):
			}
		}
	}()
}

// listener returns the socket's QUIC listener, creating it on first use so
// that Serve can be called repeatedly on one socket (a host that keeps its
// code live across sessions).
func (s *Socket) listener() (*quic.Listener, error) {
	s.lnMu.Lock()
	defer s.lnMu.Unlock()
	if s.ln != nil {
		return s.ln, nil
	}
	tlsConf, err := serverTLS()
	if err != nil {
		return nil, err
	}
	ln, err := s.tr.Listen(tlsConf, quicConfig())
	if err != nil {
		return nil, err
	}
	s.ln = ln
	return ln, nil
}

// AuthError means the peer was reached but the two sides could not agree on
// who each other were. Keeping it distinct from a network failure matters: the
// advice for a wrong or spent code is nothing like the advice for a machine
// that is switched off or firewalled.
type AuthError struct {
	Addr string
	Err  error
}

func (e *AuthError) Error() string {
	return fmt.Sprintf("%s refused us: %v", e.Addr, e.Err)
}

func (e *AuthError) Unwrap() error { return e.Err }

// Serve listens for a peer, authenticates it, and returns the first
// authenticated connection. It may be called again on the same socket to
// accept a subsequent session.
func (s *Socket) Serve(ctx context.Context, auth *Auth) (*Conn, error) {
	ln, err := s.listener()
	if err != nil {
		return nil, err
	}
	for {
		qc, err := ln.Accept(ctx)
		if err != nil {
			return nil, err
		}
		conn, err := acceptOne(ctx, qc, auth)
		if err != nil {
			// Wrong code, unknown device, or garbage: drop it and keep
			// listening rather than giving up the whole session.
			_ = qc.CloseWithError(1, "auth failed")
			continue
		}
		return conn, nil
	}
}

func acceptOne(ctx context.Context, qc *quic.Conn, auth *Auth) (*Conn, error) {
	authCtx, cancel := context.WithTimeout(ctx, authTimeout)
	defer cancel()
	stream, err := qc.AcceptStream(authCtx)
	if err != nil {
		return nil, err
	}
	return authenticate(ctx, qc, stream, auth, true)
}

// Dial races connection attempts to every candidate endpoint and returns the
// first that completes both the QUIC handshake and authentication.
func (s *Socket) Dial(ctx context.Context, endpoints []netip.AddrPort, auth *Auth) (*Conn, error) {
	if len(endpoints) == 0 {
		return nil, fmt.Errorf("no endpoints to try")
	}
	type result struct {
		conn *Conn
		err  error
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result, len(endpoints))
	for i, ep := range endpoints {
		go func(i int, ep netip.AddrPort) {
			// Stagger slightly so a LAN address wins when reachable.
			select {
			case <-time.After(time.Duration(i) * 250 * time.Millisecond):
			case <-dialCtx.Done():
				results <- result{nil, dialCtx.Err()}
				return
			}
			conn, err := s.dialOne(dialCtx, ep, auth)
			results <- result{conn, err}
		}(i, ep)
	}
	// An authentication failure is far more informative than a timeout: it
	// proves something was there, so it is reported in preference to any
	// number of unreachable addresses.
	var lastErr error
	var authErr *AuthError
	for range endpoints {
		r := <-results
		if r.err == nil {
			return r.conn, nil
		}
		var ae *AuthError
		if errors.As(r.err, &ae) && authErr == nil {
			authErr = ae
		}
		lastErr = r.err
	}
	if authErr != nil {
		return nil, authErr
	}
	return nil, fmt.Errorf("could not reach peer on any endpoint: %w", lastErr)
}

func (s *Socket) dialOne(ctx context.Context, ep netip.AddrPort, auth *Auth) (*Conn, error) {
	qc, err := s.tr.Dial(ctx, net.UDPAddrFromAddrPort(ep), clientTLS(), quicConfig())
	if err != nil {
		return nil, err
	}
	authCtx, cancel := context.WithTimeout(ctx, authTimeout)
	defer cancel()
	stream, err := qc.OpenStreamSync(authCtx)
	if err != nil {
		_ = qc.CloseWithError(1, "auth failed")
		return nil, err
	}
	conn, err := authenticate(ctx, qc, stream, auth, false)
	if err != nil {
		_ = qc.CloseWithError(1, "auth failed")
		return nil, &AuthError{Addr: ep.String(), Err: err}
	}
	return conn, nil
}

// --- TLS --------------------------------------------------------------------

// Certificates are ephemeral and unauthenticated on purpose: trust comes
// exclusively from the pairing-secret proof bound to this TLS session.
func serverTLS() (*tls.Config, error) {
	cert, err := ephemeralCert()
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{alpn},
		MinVersion:   tls.VersionTLS13,
	}, nil
}

func clientTLS() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // see comment above serverTLS
		NextProtos:         []string{alpn},
		MinVersion:         tls.VersionTLS13,
	}
}

func ephemeralCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "link"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func quicConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:  30 * time.Second,
		KeepAlivePeriod: 10 * time.Second,
	}
}

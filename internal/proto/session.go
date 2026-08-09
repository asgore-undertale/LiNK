package proto

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/cachy/link/internal/transport"
)

// Control-stream opcodes.
const (
	opBye byte = 0x01
)

// closeWait bounds how long the close handshake may take before we give up
// and tear the connection down anyway.
const closeWait = 5 * time.Second

// Session multiplexes typed streams over one authenticated connection and
// implements an explicit close handshake so that neither side tears down the
// connection while the other still has data in flight.
//
// Shutdown protocol, over the control stream established during auth:
//
//  1. Each side sends opBye once its own work is finished.
//  2. Both sides wait until they have sent their own bye and received the
//     peer's, which proves the peer has read everything we sent.
//  3. Only the host then closes the QUIC connection; the client waits for
//     that close. A single closer means no race can drop the final bytes.
type Session struct {
	conn *transport.Conn

	byeOnce   sync.Once
	closeOnce sync.Once
	closeErr  error

	peerBye chan struct{} // closed when the peer said bye, or the link died
}

// NewSession starts the control-stream reader for conn.
func NewSession(conn *transport.Conn) *Session {
	s := &Session{conn: conn, peerBye: make(chan struct{})}
	go s.readControl()
	return s
}

// PeerInfo describes the device at the other end, as proven during the
// authentication handshake.
type PeerInfo struct {
	// Key is the peer's long-term identity key.
	Key ed25519.PublicKey
	// Name is the peer's suggested display name. Cosmetic only.
	Name string
	// PairedByCode reports that the devices met via a pairing code on this
	// connection, so they should remember each other.
	PairedByCode bool
	// Endpoints are where the peer says it can be reached next time.
	Endpoints []netip.AddrPort
}

// Peer returns the authenticated identity of the other device.
func (s *Session) Peer() PeerInfo {
	return PeerInfo{
		Key:          s.conn.PeerKey,
		Name:         s.conn.PeerName,
		PairedByCode: s.conn.PairedByCode,
		Endpoints:    s.conn.PeerEndpoints,
	}
}

// RemoteAddr returns the peer's current address.
func (s *Session) RemoteAddr() string { return s.conn.QUIC.RemoteAddr().String() }

// PeerBye is closed when the peer has finished its work (or the connection
// dropped). Useful for shutting down long-running accept loops.
func (s *Session) PeerBye() <-chan struct{} { return s.peerBye }

func (s *Session) readControl() {
	defer close(s.peerBye)
	buf := make([]byte, 1)
	for {
		if _, err := io.ReadFull(s.conn.Control, buf); err != nil {
			return // EOF or connection gone: treat as peer done
		}
		if buf[0] == opBye {
			return
		}
	}
}

// Stream is one multiplexed stream. Closing it half-closes the write side,
// signalling EOF to the peer while reads keep working.
type Stream = *quic.Stream

// Open starts a new stream of the given kind, writing the kind byte.
func (s *Session) Open(ctx context.Context, k Kind) (Stream, error) {
	stream, err := s.conn.QUIC.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := stream.Write([]byte{byte(k)}); err != nil {
		stream.CancelWrite(1)
		return nil, err
	}
	return stream, nil
}

// Accept waits for the peer to open a stream. The stream's kind is not read
// here: a peer that opens a stream and then stalls must not be able to block
// every other stream, so callers read the kind on their own goroutine with
// ReadKind.
func (s *Session) Accept(ctx context.Context) (Stream, error) {
	return s.conn.QUIC.AcceptStream(ctx)
}

// kindTimeout bounds how long a new stream may take to declare its kind.
const kindTimeout = 30 * time.Second

// ReadKind reads the leading kind byte of an accepted stream.
func ReadKind(stream Stream) (Kind, error) {
	_ = stream.SetReadDeadline(time.Now().Add(kindTimeout))
	buf := make([]byte, 1)
	if _, err := io.ReadFull(stream, buf); err != nil {
		stream.CancelRead(1)
		return 0, err
	}
	_ = stream.SetReadDeadline(time.Time{})
	return Kind(buf[0]), nil
}

// sendBye announces that our side has finished. Safe to call repeatedly.
func (s *Session) sendBye() {
	s.byeOnce.Do(func() {
		_, _ = s.conn.Control.Write([]byte{opBye})
	})
}

// Close performs the shutdown handshake and releases the connection.
// It is idempotent.
func (s *Session) Close() error {
	s.closeOnce.Do(func() { s.closeErr = s.shutdown() })
	return s.closeErr
}

func (s *Session) shutdown() error {
	s.sendBye()

	// Wait for the peer to confirm it has finished reading from us.
	select {
	case <-s.peerBye:
	case <-s.conn.QUIC.Context().Done():
	case <-time.After(closeWait):
	}

	if s.conn.IsHost {
		// Exactly one side closes the connection, after both said bye.
		return ignoreExpected(s.conn.QUIC.CloseWithError(0, "bye"))
	}
	// The client waits for the host's close so the host's final bytes are
	// never dropped, then releases its own resources regardless.
	select {
	case <-s.conn.QUIC.Context().Done():
	case <-time.After(closeWait):
	}
	return ignoreExpected(s.conn.QUIC.CloseWithError(0, "bye"))
}

// ignoreExpected maps a clean shutdown to nil.
func ignoreExpected(err error) error {
	if err == nil || IsClosed(err) {
		return nil
	}
	return err
}

// IsClosed reports whether err just means "the link ended normally".
func IsClosed(err error) bool {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
		return true
	}
	var appErr *quic.ApplicationError
	if errors.As(err, &appErr) {
		return appErr.ErrorCode == 0
	}
	var idleErr *quic.IdleTimeoutError
	return errors.As(err, &idleErr)
}

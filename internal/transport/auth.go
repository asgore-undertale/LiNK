package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/cachy/link/internal/identity"
	"github.com/cachy/link/internal/pairing"
)

// Auth states how this side proves who it is, and whom it will accept.
//
// Two things can authorise a connection:
//
//   - the pairing secret from a code, used the first time two devices meet;
//   - a long-term identity key, used every time after that.
//
// Both are bound to the TLS key exporter of this particular connection, so a
// machine in the middle cannot replay either one onto a different connection.
type Auth struct {
	// Identity is this device's long-term key pair. Required.
	Identity *identity.Identity

	// Secret enables code-based pairing when set.
	Secret *[pairing.SecretLen]byte

	// SecretFunc, when set, is consulted instead of Secret on every
	// attempt. A service uses it so that a pairing code is only accepted
	// while someone with local access has opened a pairing window, and
	// stops working the moment that window closes.
	SecretFunc func() *[pairing.SecretLen]byte

	// Expect, when set, demands exactly this peer key. The connecting side
	// uses it to be sure it reached the device it meant to reach.
	Expect ed25519.PublicKey

	// Accept, when set, authorises peer keys this device already knows.
	// The host uses it to let previously paired devices back in.
	Accept func(ed25519.PublicKey) bool

	// Endpoints are the addresses this device is currently reachable at.
	// They are advertised to the peer so its saved record stays current: a
	// host that changes address, or gains a router mapping it did not have
	// before, would otherwise be unreachable until someone carried a code
	// across by hand.
	Endpoints []netip.AddrPort
}

// authMsg is the single message each side sends to prove itself.
type authMsg struct {
	// Name is a suggested display name; purely cosmetic and untrusted.
	Name string `json:"name"`
	// PubKey is the sender's long-term identity key.
	PubKey []byte `json:"pubkey"`
	// Sig proves possession of PubKey, over role and the channel binding.
	Sig []byte `json:"sig"`
	// MAC proves knowledge of the pairing secret, when one is in play.
	MAC []byte `json:"mac,omitempty"`
	// Endpoints are where the sender says it can be reached. It is a hint
	// for next time, not a credential: it is only trusted because the
	// signature above proves who sent it.
	Endpoints []string `json:"endpoints,omitempty"`
}

// binding returns this connection's channel binding for the given role. Both
// ends compute the same exporter, so a proof made for one connection is
// worthless on any other.
func binding(qc *quic.Conn, role string) ([]byte, error) {
	cs := qc.ConnectionState().TLS
	exporter, err := cs.ExportKeyingMaterial(exporterLabel, nil, 32)
	if err != nil {
		return nil, err
	}
	return append([]byte(role+"|"), exporter...), nil
}

func (a *Auth) sign(qc *quic.Conn, role string) (*authMsg, error) {
	msg, err := binding(qc, role)
	if err != nil {
		return nil, err
	}
	out := &authMsg{
		Name:   a.Identity.Name,
		PubKey: a.Identity.Public(),
		Sig:    ed25519.Sign(a.Identity.Private, msg),
	}
	for _, ep := range a.Endpoints {
		out.Endpoints = append(out.Endpoints, ep.String())
	}
	if secret := a.secret(); secret != nil {
		mac := hmac.New(sha256.New, secret[:])
		mac.Write(msg)
		out.MAC = mac.Sum(nil)
	}
	return out, nil
}

// secret returns the pairing secret in force right now, if any.
func (a *Auth) secret() *[pairing.SecretLen]byte {
	if a.SecretFunc != nil {
		return a.SecretFunc()
	}
	return a.Secret
}

// verify checks the peer's message and reports how it was authorised.
func (a *Auth) verify(qc *quic.Conn, role string, got *authMsg) (pairedByCode bool, err error) {
	if len(got.PubKey) != ed25519.PublicKeySize {
		return false, fmt.Errorf("peer sent a malformed identity key")
	}
	peer := ed25519.PublicKey(got.PubKey)

	// A device must never pair with itself. It happens when both ends of a
	// test run on one machine, and leaves a nonsense entry that can never
	// be connected to.
	if peer.Equal(a.Identity.Public()) {
		return false, fmt.Errorf("refusing to connect to this same device")
	}

	msg, err := binding(qc, role)
	if err != nil {
		return false, err
	}
	// Possession of the key is required in every mode: it is what ties the
	// stored identity to this connection.
	if !ed25519.Verify(peer, msg, got.Sig) {
		return false, fmt.Errorf("peer failed to prove its identity key")
	}

	// Authorisation.
	if a.Expect != nil {
		if !a.Expect.Equal(peer) {
			return false, fmt.Errorf("peer identity does not match the one saved for this device "+
				"(expected %s, got %s); if the device was reinstalled, pair it again with a code",
				identity.Fingerprint(a.Expect), identity.Fingerprint(peer))
		}
		return false, nil
	}
	if secret := a.secret(); secret != nil && len(got.MAC) > 0 {
		mac := hmac.New(sha256.New, secret[:])
		mac.Write(msg)
		if hmac.Equal(got.MAC, mac.Sum(nil)) {
			return true, nil
		}
	}
	if a.Accept != nil && a.Accept(peer) {
		return false, nil
	}
	return false, fmt.Errorf("peer is not authorised (wrong code, or an unknown device)")
}

// authenticate runs the handshake. The client speaks first so that a caller
// with the wrong code learns nothing about ours.
func authenticate(ctx context.Context, qc *quic.Conn, stream *quic.Stream, a *Auth, isHost bool) (*Conn, error) {
	if a == nil || a.Identity == nil {
		return nil, fmt.Errorf("no identity configured")
	}
	ctx, cancel := context.WithTimeout(ctx, authTimeout)
	defer cancel()
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}

	send := func(role string) error {
		msg, err := a.sign(qc, role)
		if err != nil {
			return err
		}
		return writeJSON(stream, msg)
	}

	var (
		paired  bool
		peerMsg authMsg
		err     error
	)
	if isHost {
		// Read the client's proof, then answer.
		if err = readJSON(stream, &peerMsg); err != nil {
			return nil, err
		}
		if paired, err = a.verify(qc, "client", &peerMsg); err != nil {
			return nil, err
		}
		if err = send("server"); err != nil {
			return nil, err
		}
	} else {
		if err = send("client"); err != nil {
			return nil, err
		}
		if err = readJSON(stream, &peerMsg); err != nil {
			return nil, fmt.Errorf("peer did not complete authentication: %w", err)
		}
		if paired, err = a.verify(qc, "server", &peerMsg); err != nil {
			return nil, err
		}
	}

	_ = stream.SetDeadline(time.Time{})
	return &Conn{
		QUIC:          qc,
		Control:       stream,
		IsHost:        isHost,
		PeerKey:       ed25519.PublicKey(peerMsg.PubKey),
		PeerName:      peerMsg.Name,
		PairedByCode:  paired,
		PeerEndpoints: parseEndpoints(peerMsg.Endpoints),
	}, nil
}

// maxEndpoints caps how many addresses a peer may advertise, so the message
// stays small and a hostile peer cannot fill our store.
const maxEndpoints = 8

// parseEndpoints reads advertised addresses, discarding anything unusable.
func parseEndpoints(list []string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range list {
		if len(out) >= maxEndpoints {
			break
		}
		if ep, err := netip.ParseAddrPort(s); err == nil && ep.Addr().IsValid() && ep.Port() != 0 {
			out = append(out, ep)
		}
	}
	return out
}

// maxAuthMsg bounds the handshake message so a hostile peer cannot force a
// large allocation before it has proved anything.
const maxAuthMsg = 8 << 10

func writeJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxAuthMsg {
		return fmt.Errorf("auth message too large")
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func readJSON(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxAuthMsg {
		return fmt.Errorf("auth message too large")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// Package pairing encodes everything one device needs to reach and
// authenticate the other into a single code the user carries by hand
// (typed or scanned as a QR). The human replaces the rendezvous server.
package pairing

import (
	"crypto/rand"
	"fmt"
	"net/netip"
	"strings"

	"encoding/base32"
)

// SecretLen is the length in bytes of the shared pairing secret.
// 128 bits: unguessable even offline.
const SecretLen = 16

const (
	version  = 1
	prefix   = "link-"
	groupLen = 4
)

// Code carries the pairing secret and the issuing device's candidate
// endpoints (LAN addresses and, when available, a router-mapped public one).
type Code struct {
	Secret    [SecretLen]byte
	Endpoints []netip.AddrPort
}

// NewCode creates a Code with a fresh random secret.
func NewCode(endpoints []netip.AddrPort) (*Code, error) {
	c := &Code{Endpoints: endpoints}
	if _, err := rand.Read(c.Secret[:]); err != nil {
		return nil, err
	}
	return c, nil
}

// encoding is unpadded lowercase base32 without easily-confused characters
// being an issue (RFC 4648 alphabet, rendered lowercase for typing comfort).
var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// String renders the code as "link-xxxx-xxxx-...", grouped for typing.
func (c *Code) String() string {
	b := c.marshal()
	s := strings.ToLower(encoding.EncodeToString(b))
	var groups []string
	for len(s) > groupLen {
		groups = append(groups, s[:groupLen])
		s = s[groupLen:]
	}
	groups = append(groups, s)
	return prefix + strings.Join(groups, "-")
}

// Parse decodes a code string produced by String. It is forgiving about
// case, whitespace and separator placement.
func Parse(s string) (*Code, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, prefix)
	s = strings.TrimPrefix(s, "link") // tolerate the prefix dash being stripped
	s = strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, s)
	b, err := encoding.DecodeString(strings.ToUpper(s))
	if err != nil {
		return nil, fmt.Errorf("not a valid link code: %w", err)
	}
	return unmarshal(b)
}

// Binary layout:
//
//	byte    0     version
//	bytes   1..16 secret
//	then per endpoint:
//	  byte  0     family: 4 or 6
//	  bytes 1..n  address (4 or 16 bytes)
//	  bytes n+1,2 port (big endian)
func (c *Code) marshal() []byte {
	out := make([]byte, 0, 1+SecretLen+len(c.Endpoints)*19)
	out = append(out, version)
	out = append(out, c.Secret[:]...)
	for _, ep := range c.Endpoints {
		addr := ep.Addr().Unmap()
		if addr.Is4() {
			a4 := addr.As4()
			out = append(out, 4)
			out = append(out, a4[:]...)
		} else {
			a16 := addr.As16()
			out = append(out, 6)
			out = append(out, a16[:]...)
		}
		out = append(out, byte(ep.Port()>>8), byte(ep.Port()))
	}
	return out
}

func unmarshal(b []byte) (*Code, error) {
	if len(b) < 1+SecretLen {
		return nil, fmt.Errorf("link code too short")
	}
	if b[0] != version {
		return nil, fmt.Errorf("link code version %d not supported (want %d); are both devices running the same link version?", b[0], version)
	}
	c := &Code{}
	copy(c.Secret[:], b[1:1+SecretLen])
	rest := b[1+SecretLen:]
	for len(rest) > 0 {
		var addrLen int
		switch rest[0] {
		case 4:
			addrLen = 4
		case 6:
			addrLen = 16
		default:
			return nil, fmt.Errorf("malformed link code")
		}
		if len(rest) < 1+addrLen+2 {
			return nil, fmt.Errorf("malformed link code")
		}
		addr, _ := netip.AddrFromSlice(rest[1 : 1+addrLen])
		port := uint16(rest[1+addrLen])<<8 | uint16(rest[1+addrLen+1])
		c.Endpoints = append(c.Endpoints, netip.AddrPortFrom(addr.Unmap(), port))
		rest = rest[1+addrLen+2:]
	}
	return c, nil
}

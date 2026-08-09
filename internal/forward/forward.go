// Package forward implements TCP port forwarding over link streams, in both
// directions:
//
//	local   (-L)  listen here, dial on the peer
//	reverse (-R)  listen on the peer, dial here
//
// Each accepted TCP connection gets its own stream, so they are independent.
package forward

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/cachy/link/internal/proto"
)

// Spec is a parsed forwarding request.
type Spec struct {
	// ListenHost is the interface to bind ("" means loopback only).
	ListenHost string
	ListenPort uint16
	TargetHost string
	TargetPort uint16
}

func (s Spec) String() string {
	return fmt.Sprintf("%s:%d -> %s:%d", s.listenHostOrLoopback(), s.ListenPort, s.TargetHost, s.TargetPort)
}

func (s Spec) listenHostOrLoopback() string {
	if s.ListenHost == "" {
		return "127.0.0.1"
	}
	return s.ListenHost
}

// ListenAddr is the address to bind for this spec.
func (s Spec) ListenAddr() string {
	return net.JoinHostPort(s.listenHostOrLoopback(), strconv.Itoa(int(s.ListenPort)))
}

// Target is the forwarding destination as a proto header.
func (s Spec) Target() proto.ForwardHeader {
	return proto.ForwardHeader{Host: s.TargetHost, Port: s.TargetPort}
}

// ParseSpec accepts "lport:thost:tport" or "lhost:lport:thost:tport",
// the same shapes ssh -L and -R use.
func ParseSpec(s string) (Spec, error) {
	parts := strings.Split(s, ":")
	var spec Spec
	switch len(parts) {
	case 3:
		// lport:thost:tport
	case 4:
		spec.ListenHost = parts[0]
		parts = parts[1:]
	default:
		return spec, fmt.Errorf("bad forward spec %q: want [bind:]port:host:port", s)
	}
	lport, err := strconv.ParseUint(parts[0], 10, 16)
	if err != nil {
		return spec, fmt.Errorf("bad listen port in %q: %w", s, err)
	}
	tport, err := strconv.ParseUint(parts[2], 10, 16)
	if err != nil {
		return spec, fmt.Errorf("bad target port in %q: %w", s, err)
	}
	if parts[1] == "" {
		return spec, fmt.Errorf("bad forward spec %q: empty target host", s)
	}
	spec.ListenPort = uint16(lport)
	spec.TargetHost = parts[1]
	spec.TargetPort = uint16(tport)
	return spec, nil
}

// Local binds the spec's listen address and tunnels every accepted
// connection to the peer, which dials the target. It blocks until ctx ends.
//
// ready, when non-nil, receives the result of binding the listener before any
// tunnelling starts. Callers use it to surface "address already in use"
// instead of silently forwarding nothing.
func Local(ctx context.Context, sess *proto.Session, spec Spec, logf func(string, ...any), ready chan<- error) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", spec.ListenAddr())
	if err != nil {
		err = fmt.Errorf("cannot listen on %s: %w", spec.ListenAddr(), err)
		if ready != nil {
			ready <- err
		}
		return err
	}
	defer ln.Close()
	if ready != nil {
		ready <- nil
	}
	logf("forwarding %s", spec)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer conn.Close()
			stream, err := sess.Open(ctx, proto.KindForward)
			if err != nil {
				logf("forward %s: %v", spec, err)
				return
			}
			defer stream.Close()
			if err := proto.WriteMessage(stream, spec.Target()); err != nil {
				logf("forward %s: %v", spec, err)
				return
			}
			var reply proto.Reply
			if err := proto.ReadMessage(stream, &reply); err != nil {
				logf("forward %s: %v", spec, err)
				return
			}
			if err := reply.Err(); err != nil {
				logf("forward %s: %v", spec, err)
				return
			}
			splice(conn, stream)
		}()
	}
}

// ServeForward answers an incoming KindForward stream by dialing the
// requested target and splicing the two together.
func ServeForward(ctx context.Context, stream io.ReadWriteCloser, allow func(proto.ForwardHeader) error) error {
	defer stream.Close()

	var hdr proto.ForwardHeader
	if err := proto.ReadMessage(stream, &hdr); err != nil {
		return err
	}
	if allow != nil {
		if err := allow(hdr); err != nil {
			_ = proto.WriteMessage(stream, proto.Reply{Error: err.Error()})
			return err
		}
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", hdr.Addr())
	if err != nil {
		_ = proto.WriteMessage(stream, proto.Reply{Error: fmt.Sprintf("cannot reach %s", hdr.Addr())})
		return err
	}
	defer conn.Close()
	if err := proto.WriteMessage(stream, proto.Reply{OK: true}); err != nil {
		return err
	}
	splice(conn, stream)
	return nil
}

// RequestReverse asks the peer to listen on spec.ListenPort and tunnel
// connections back to us. It returns once the peer confirms.
func RequestReverse(ctx context.Context, sess *proto.Session, spec Spec) error {
	stream, err := sess.Open(ctx, proto.KindReverse)
	if err != nil {
		return err
	}
	req := proto.ReverseRequest{ListenPort: spec.ListenPort, Target: spec.Target()}
	if err := proto.WriteMessage(stream, req); err != nil {
		return err
	}
	var reply proto.Reply
	if err := proto.ReadMessage(stream, &reply); err != nil {
		return err
	}
	if err := reply.Err(); err != nil {
		return err
	}
	// The stream stays open for the life of the forward: closing it is how
	// the peer learns to stop listening.
	go func() {
		<-ctx.Done()
		stream.Close()
	}()
	return nil
}

// ServeReverse answers an incoming KindReverse stream: it starts a local
// listener and opens a KindForward stream back to the requester for every
// accepted connection. It blocks until the request stream closes.
func ServeReverse(ctx context.Context, sess *proto.Session, stream io.ReadWriteCloser, allowed bool, logf func(string, ...any)) error {
	defer stream.Close()

	var req proto.ReverseRequest
	if err := proto.ReadMessage(stream, &req); err != nil {
		return err
	}
	if !allowed {
		return proto.WriteMessage(stream, proto.Reply{Error: "peer does not allow reverse forwards"})
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var lc net.ListenConfig
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(req.ListenPort)))
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		_ = proto.WriteMessage(stream, proto.Reply{Error: fmt.Sprintf("cannot listen on %s", addr)})
		return err
	}
	defer ln.Close()
	if err := proto.WriteMessage(stream, proto.Reply{OK: true}); err != nil {
		return err
	}
	logf("reverse forward listening on %s -> %s", addr, req.Target.Addr())

	// The requester closing the stream tears the listener down.
	go func() {
		_, _ = io.Copy(io.Discard, stream)
		cancel()
		_ = ln.Close()
	}()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer conn.Close()
			s, err := sess.Open(ctx, proto.KindForward)
			if err != nil {
				return
			}
			defer s.Close()
			if err := proto.WriteMessage(s, req.Target); err != nil {
				return
			}
			var reply proto.Reply
			if err := proto.ReadMessage(s, &reply); err != nil || reply.Err() != nil {
				return
			}
			splice(conn, s)
		}()
	}
}

// splice copies bidirectionally until either side finishes.
func splice(conn net.Conn, stream io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(stream, conn)
		// Half-close: the peer sees EOF but can still send its reply.
		_ = stream.Close()
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, stream)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

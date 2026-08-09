package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/cachy/link/internal/agent"
	"github.com/cachy/link/internal/pairing"
	"github.com/cachy/link/internal/proto"
	"github.com/cachy/link/internal/transport"
)

// drainTimeout bounds how long we wait for in-flight work once the peer has
// signed off. The remaining data is already in flight, so this only has to
// cover writing it out.
const drainTimeout = 60 * time.Second

// Policy is what this device offers to a connected peer. It is the same type
// the stream dispatcher takes, so there is nothing to keep in step.
type Policy = agent.Policy

// DefaultPolicy is what a host offers unless told otherwise.
func DefaultPolicy() Policy {
	return Policy{Shell: true, Files: true, Read: true, Forward: true, Reverse: true}
}

// Offered lists the enabled services, for display.
func Offered(p Policy) []string {
	var out []string
	for i, on := range []bool{p.Shell, p.Files, p.Read, p.Forward, p.Reverse} {
		if on {
			out = append(out, ServiceNames[i])
		}
	}
	if len(out) == 0 {
		return []string{"nothing"}
	}
	return out
}

// ServiceNames are the values accepted by ParsePolicy, in the order Offered
// reports them.
var ServiceNames = []string{"shell", "files", "read", "forward", "reverse"}

// ParsePolicy reads a comma-separated service list such as
// "shell,files,forward", or "all".
func ParsePolicy(spec string) (Policy, error) {
	p := Policy{}
	if strings.TrimSpace(spec) == "" {
		return p, nil
	}
	for _, name := range strings.Split(spec, ",") {
		switch strings.TrimSpace(name) {
		case "":
		case "shell":
			p.Shell = true
		case "files":
			p.Files = true
		case "read":
			p.Read = true
		case "forward":
			p.Forward = true
		case "reverse":
			p.Reverse = true
		case "all":
			p.Shell, p.Files, p.Read, p.Forward, p.Reverse = true, true, true, true, true
		default:
			return p, fmt.Errorf("unknown service %q; choose from %s or all",
				name, strings.Join(ServiceNames, ","))
		}
	}
	return p, nil
}

// serve runs the stream-accept loop for a session.
func serve(ctx context.Context, sess *proto.Session, p Policy, ui UI) error {
	p.Logf = ui.Logf
	return agent.Serve(ctx, sess, p)
}

// hostWait accepts one authenticated peer, punching toward any reply code the
// user supplies in the meantime.
func (a *App) hostWait(ctx context.Context, e *endpoints, auth *transport.Auth, replyCodes <-chan string) (*proto.Session, error) {
	punchCtx, stopPunch := context.WithCancel(ctx)
	defer stopPunch()

	type result struct {
		conn *transport.Conn
		err  error
	}
	res := make(chan result, 1)
	go func() {
		conn, err := e.sock.Serve(ctx, auth)
		res <- result{conn, err}
	}()

	for {
		select {
		case r := <-res:
			if r.err != nil {
				return nil, r.err
			}
			return proto.NewSession(r.conn), nil
		case line, ok := <-replyCodes:
			if !ok {
				replyCodes = nil
				continue
			}
			reply, err := pairing.Parse(line)
			if err != nil {
				a.ui.Logf("invalid reply code: %v", err)
				continue
			}
			e.sock.Punch(punchCtx, reply.Endpoints)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// hostSession serves one connected peer until it goes away, then drains any
// work still in flight before tearing the connection down.
func (a *App) hostSession(ctx context.Context, sess *proto.Session, policy Policy) error {
	defer sess.Close()
	a.ui.Logf("connected to %s", sess.RemoteAddr())

	acceptCtx, stopAccepting := context.WithCancel(ctx)
	defer stopAccepting()

	serveErr := make(chan error, 1)
	go func() { serveErr <- serve(acceptCtx, sess, policy, a.ui) }()

	select {
	case err := <-serveErr:
		if err != nil && !proto.IsClosed(err) {
			return err
		}
	case <-sess.PeerBye():
		stopAccepting()
		select {
		case <-serveErr: // handlers drained
		case <-time.After(drainTimeout):
			a.ui.Logf("warning: still busy after %s, closing anyway", drainTimeout)
		}
	case <-ctx.Done():
		stopAccepting()
		select {
		case <-serveErr:
		case <-time.After(drainTimeout):
		}
	}
	_ = sess.Close()
	return nil
}

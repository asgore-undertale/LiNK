// Package agent runs the stream-accept loop. Both sides of a link run it:
// the host to offer shell/file/forward services, and the client to service
// reverse forwards opened back toward it.
package agent

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/cachy/link/internal/forward"
	"github.com/cachy/link/internal/proto"
	"github.com/cachy/link/internal/shell"
	"github.com/cachy/link/internal/xfer"
)

// Policy decides which incoming stream kinds are honoured.
type Policy struct {
	Shell   bool // allow the peer to open a remote shell here
	Files   bool // allow the peer to send files here
	Read    bool // allow the peer to fetch files from here
	Forward bool // allow the peer to tunnel TCP through here
	Reverse bool // allow the peer to open listening ports here

	// ForwardAllow decides whether an incoming forward may dial a target.
	// Nil means any target is permitted, which is only appropriate for a
	// host that has deliberately offered forwarding as a service.
	//
	// The connecting side must always set it. Otherwise a hostile host
	// could use a reverse tunnel to reach anything the client can, such as
	// its own loopback services or the rest of its network.
	ForwardAllow func(proto.ForwardHeader) error

	// Logf reports activity; required.
	Logf func(string, ...any)
}

// Serve accepts streams until the context ends or the link closes.
//
// It does not return until every stream it started handling has finished, so
// a caller that stops accepting and waits for Serve knows no work is still in
// flight. Tearing the connection down while a handler is mid-transfer would
// truncate the file it is writing.
func Serve(ctx context.Context, sess *proto.Session, p Policy) error {
	var inFlight sync.WaitGroup
	defer inFlight.Wait()

	for {
		stream, err := sess.Accept(ctx)
		if err != nil {
			if proto.IsClosed(err) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		inFlight.Add(1)
		go func() {
			defer inFlight.Done()
			handle(ctx, sess, p, stream)
		}()
	}
}

// handle reads the stream's kind and services it. Reading the kind here,
// rather than in the accept loop, keeps one stalled peer stream from
// blocking every other stream on the link.
func handle(ctx context.Context, sess *proto.Session, p Policy, stream proto.Stream) {
	kind, err := proto.ReadKind(stream)
	if err != nil {
		if !proto.IsClosed(err) {
			p.Logf("stream rejected: %v", err)
		}
		return
	}
	if err := dispatch(ctx, sess, p, kind, stream); err != nil && !proto.IsClosed(err) {
		p.Logf("%s: %v", kind, err)
	}
}

func dispatch(ctx context.Context, sess *proto.Session, p Policy, kind proto.Kind, stream proto.Stream) error {
	switch kind {
	case proto.KindShell:
		if !p.Shell {
			// Answer in the shell stream's framing so the client shows
			// the reason rather than a protocol error.
			_ = shell.Refuse(stream, "link: the peer does not allow remote shells")
			return fmt.Errorf("refused a shell request: shell is disabled")
		}
		p.Logf("remote shell opened")
		defer p.Logf("remote shell closed")
		return shell.Serve(stream)

	case proto.KindPush:
		path, err := xfer.Receive(stream, xfer.Config{NoWrite: !p.Files})
		if err != nil {
			return err
		}
		p.Logf("received %s", path)
		return nil

	case proto.KindPull:
		return xfer.ServePull(stream, xfer.Config{NoRead: !p.Read})

	case proto.KindForward:
		if !p.Forward {
			return refuse(stream, "port forwarding is disabled")
		}
		return forward.ServeForward(ctx, stream, p.ForwardAllow)

	case proto.KindReverse:
		return forward.ServeReverse(ctx, sess, stream, p.Reverse, p.Logf)

	}
	stream.CancelRead(1)
	return fmt.Errorf("peer opened an unknown stream kind %d", byte(kind))
}

func refuse(stream io.WriteCloser, msg string) error {
	_ = proto.WriteMessage(stream, proto.Reply{Error: msg})
	_ = stream.Close()
	return fmt.Errorf("%s", msg)
}

// AllowOnly builds a ForwardAllow that permits exactly the given targets.
//
// Comparison is on the address as written, because that is what the peer
// sends and what the user authorised. Resolving names first would let a host
// name any alias of an address it was never given.
func AllowOnly(targets []proto.ForwardHeader) func(proto.ForwardHeader) error {
	permitted := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		permitted[strings.ToLower(t.Addr())] = struct{}{}
	}
	return func(want proto.ForwardHeader) error {
		if _, ok := permitted[strings.ToLower(want.Addr())]; ok {
			return nil
		}
		return fmt.Errorf("this device did not offer a tunnel to %s", want.Addr())
	}
}

// HumanBytes renders a byte count compactly.
func HumanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

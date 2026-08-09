package app

import (
	"context"
	"fmt"
	"sync"

	"github.com/cachy/link/internal/forward"
	"github.com/cachy/link/internal/proto"
	"github.com/cachy/link/internal/shell"
	"github.com/cachy/link/internal/xfer"
)

// Link is an authenticated connection to another device, plus every
// operation that can be performed over it. Both front-ends drive this same
// type, which is what keeps them at parity.
type Link struct {
	app       *App
	sess      *proto.Session
	endpoints *endpoints

	mu     sync.Mutex
	closed bool

	serveOnce sync.Once
	serveStop context.CancelFunc
	serveDone chan struct{}
}

// Closed is closed when the peer signs off or the link dies.
func (l *Link) Closed() <-chan struct{} { return l.sess.PeerBye() }

// ServeIncoming starts handling streams the peer opens toward us. A
// connecting device needs this for reverse forwards. It is safe to call more
// than once; only the first call takes effect.
func (l *Link) ServeIncoming(ctx context.Context, p Policy) {
	l.serveOnce.Do(func() {
		serveCtx, stop := context.WithCancel(ctx)
		l.serveStop = stop
		l.serveDone = make(chan struct{})
		go func() {
			defer close(l.serveDone)
			_ = serve(serveCtx, l.sess, p, l.app.ui)
		}()
	})
}

// Shell runs an interactive terminal on the peer, wired to this process's
// real terminal.
func (l *Link) Shell(ctx context.Context) (int, error) {
	stream, err := l.sess.Open(ctx, proto.KindShell)
	if err != nil {
		return -1, err
	}
	return shell.Run(ctx, stream)
}

// Push copies a local file or directory to dest on the peer. It returns once
// the peer confirms everything was written.
func (l *Link) Push(ctx context.Context, path, dest string, ask xfer.Resolver) error {
	stream, err := l.sess.Open(ctx, proto.KindPush)
	if err != nil {
		return err
	}
	if err := xfer.Push(stream, path, dest, l.app.ui.Progress, ask); err != nil {
		return fmt.Errorf("pushing %s: %w", path, err)
	}
	l.app.ui.Logf("pushed %s", path)
	return nil
}

// Pull fetches a file or directory from the peer into destDir, returning the
// local path created.
func (l *Link) Pull(ctx context.Context, remotePath, destDir string, ask xfer.Resolver) (string, error) {
	stream, err := l.sess.Open(ctx, proto.KindPull)
	if err != nil {
		return "", err
	}
	dest, err := xfer.Pull(stream, remotePath, destDir, l.app.ui.Progress, ask)
	if err != nil {
		return "", fmt.Errorf("pulling %s: %w", remotePath, err)
	}
	l.app.ui.Logf("saved %s", dest)
	return dest, nil
}

// Forward tunnels a local port to a target reachable from the peer. It runs
// until ctx ends and reports failures through the UI.
func (l *Link) Forward(ctx context.Context, spec forward.Spec) error {
	// Bind before reporting success, so the caller learns about "address
	// already in use" instead of a silent no-op.
	ready := make(chan error, 1)
	go func() {
		err := forward.Local(ctx, l.sess, spec, l.app.ui.Logf, ready)
		if err != nil && ctx.Err() == nil {
			l.app.ui.Logf("forward %s stopped: %v", spec, err)
		}
	}()
	if err := <-ready; err != nil {
		return err
	}
	return nil
}

// Reverse asks the peer to listen on a port and tunnel it back to us.
func (l *Link) Reverse(ctx context.Context, spec forward.Spec) error {
	if err := forward.RequestReverse(ctx, l.sess, spec); err != nil {
		return fmt.Errorf("reverse forward %s: %w", spec, err)
	}
	l.app.ui.Logf("reverse forwarding %s", spec)
	return nil
}

// Close shuts the link down, waiting for in-flight work first.
func (l *Link) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	l.mu.Unlock()

	if l.serveStop != nil {
		l.serveStop()
		<-l.serveDone
	}
	err := l.sess.Close()
	l.endpoints.Close()
	return err
}

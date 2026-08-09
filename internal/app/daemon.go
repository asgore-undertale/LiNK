package app

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/cachy/link/internal/control"
	"github.com/cachy/link/internal/pairing"
	"github.com/cachy/link/internal/transport"
)

// PairingWindow is how long a code handed out by "link pair" stays usable.
// A service is always listening, so a code that never expired would be a
// standing invitation to anyone who saw it once.
const PairingWindow = 10 * time.Minute

// Daemon is link running unattended: it listens continuously, accepts devices
// it already knows, and only accepts a new one while someone with local
// access has asked it to pair.
type Daemon struct {
	app       *App
	policy    Policy
	port      uint16
	advertise string
	since     time.Time
	// keepPairingOpen leaves the code usable for as long as the process
	// runs. "link host" is exactly this daemon with the pairing window
	// pinned open and no control socket.
	keepPairingOpen bool
	// once stops after the first device disconnects.
	once bool

	e *endpoints

	mu sync.Mutex
	// code is the live pairing code, nil unless pairing is open.
	code *pairing.Code
	// pairingUntil is when that code stops being accepted.
	pairingUntil time.Time
	// peer is the currently connected device.
	peer string
	// replies carries reply codes for hole punching.
	replies chan string

	// ready is closed once endpoints have been gathered. Asking the router
	// for a port mapping takes seconds, and "link pair" run straight after
	// "link service start" should wait for that rather than fail.
	ready chan struct{}
}

// NewDaemon prepares an unattended host. Call Run to start serving.
//
// port should be stable across restarts, or every device that saved this
// machine's address would have to pair again after a reboot.
func NewDaemon(a *App, policy Policy, port uint16, advertise string) *Daemon {
	return &Daemon{
		app:       a,
		policy:    policy,
		port:      port,
		advertise: advertise,
		since:     time.Now(),
		replies:   make(chan string, 4),
		ready:     make(chan struct{}),
	}
}

// Run listens until ctx ends.
func (d *Daemon) Run(ctx context.Context) error {
	e, err := openEndpoints(d.port)
	if err != nil {
		return err
	}
	d.e = e
	defer e.Close()

	if err := e.gather(ctx, d.app.ui, d.advertise); err != nil {
		return err
	}
	close(d.ready)
	d.app.ui.Logf("this device: %s (%s)", d.app.Name(), d.app.Fingerprint())
	d.app.ui.Logf("listening on: %s", DescribeEndpoints(e.list))
	d.app.ui.Logf("offering: %s", strings.Join(Offered(d.policy), ", "))
	if names := d.app.PeerNames(); len(names) > 0 {
		d.app.ui.Logf("paired devices: %s", strings.Join(names, ", "))
	} else {
		d.app.ui.Logf("no paired devices yet; run \"link pair\" on this machine to add one")
	}

	auth := &transport.Auth{
		Identity:  d.app.id,
		Endpoints: e.list,
		// Secret is resolved per attempt, so a code only works while a
		// pairing window is open.
		SecretFunc: d.activeSecret,
		Accept:     d.app.knownPeer,
	}

	for {
		sess, err := d.app.hostWait(ctx, e, auth, d.replies)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		info := sess.Peer()
		if info.PairedByCode && !d.keepPairingOpen {
			// A code is good for exactly one device.
			d.closePairing()
		}
		d.app.remember(sess, nil)

		d.setPeer(info.Name)
		d.app.ui.Logf("serving %s", info.Name)
		_ = d.app.hostSession(ctx, sess, d.policy)
		d.setPeer("")
		d.app.ui.Logf("%s disconnected", info.Name)

		if d.once || ctx.Err() != nil {
			return nil
		}
		d.app.ui.Logf("waiting for the next connection...")
	}
}

// HostInteractive runs a one-terminal host: the same daemon, with the pairing
// code shown straight away and left usable, and no control socket. show is
// called once the code exists; replies carries reply codes typed in for hole
// punching.
func (a *App) HostInteractive(ctx context.Context, policy Policy, port uint16, advertise string, once bool, replies <-chan string, show func(*pairing.Code, string)) error {
	d := NewDaemon(a, policy, port, advertise)
	d.keepPairingOpen = true
	d.once = once

	errs := make(chan error, 1)
	go func() { errs <- d.Run(ctx) }()

	if err := d.waitReady(ctx); err != nil {
		// Run failed before it ever listened; its error is the useful one.
		select {
		case err := <-errs:
			return err
		default:
			return err
		}
	}
	code, _, err := d.StartPairing(ctx)
	if err != nil {
		return err
	}
	show(code, DescribeEndpoints(d.Endpoints()))

	go func() {
		for line := range replies {
			if err := d.SubmitReplyCode(ctx, line); err != nil {
				a.ui.Logf("invalid reply code: %v", err)
				continue
			}
			a.ui.Logf("hole-punching toward peer...")
		}
	}()
	return <-errs
}

// activeSecret returns the pairing secret while a window is open.
func (d *Daemon) activeSecret() *[pairing.SecretLen]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.code == nil || time.Now().After(d.pairingUntil) {
		return nil
	}
	secret := d.code.Secret
	return &secret
}

func (d *Daemon) setPeer(name string) {
	d.mu.Lock()
	d.peer = name
	d.mu.Unlock()
}

func (d *Daemon) closePairing() {
	d.mu.Lock()
	d.code = nil
	d.pairingUntil = time.Time{}
	d.mu.Unlock()
}

// StartPairing opens a pairing window and returns the code to carry to the
// other device. It waits for the service to finish starting.
func (d *Daemon) StartPairing(ctx context.Context) (*pairing.Code, time.Time, error) {
	if err := d.waitReady(ctx); err != nil {
		return nil, time.Time{}, err
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.e == nil || len(d.e.list) == 0 {
		return nil, time.Time{}, fmt.Errorf("service has no usable network address")
	}
	code, err := pairing.NewCode(d.e.list)
	if err != nil {
		return nil, time.Time{}, err
	}
	d.code = code
	d.pairingUntil = time.Now().Add(PairingWindow)
	return code, d.pairingUntil, nil
}

// waitReady blocks until the service has gathered its endpoints.
func (d *Daemon) waitReady(ctx context.Context) error {
	select {
	case <-d.ready:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("service is still starting up")
	}
}

// Ready reports whether the service has finished starting.
func (d *Daemon) Ready() bool {
	select {
	case <-d.ready:
		return true
	default:
		return false
	}
}

// SubmitReplyCode punches toward a peer that could not reach us.
func (d *Daemon) SubmitReplyCode(ctx context.Context, text string) error {
	reply, err := pairing.Parse(text)
	if err != nil {
		return err
	}
	if err := d.waitReady(ctx); err != nil {
		return err
	}
	d.e.sock.Punch(ctx, reply.Endpoints)
	select {
	case d.replies <- text:
	default:
	}
	return nil
}

// Endpoints describes where the daemon is reachable.
func (d *Daemon) Endpoints() []netip.AddrPort {
	if d.e == nil {
		return nil
	}
	return d.e.list
}

// --- control interface ------------------------------------------------------

// Handle answers a request from the local command line. It implements
// control.Handler, which is how "link pair" and "link status" reach a service
// that has no terminal of its own.
func (d *Daemon) Handle(ctx context.Context, req control.Request) control.Response {
	switch req.Op {
	case control.OpStatus:
		return control.Response{Status: d.status()}

	case control.OpPair:
		code, until, err := d.StartPairing(ctx)
		if err != nil {
			return control.Response{Error: err.Error()}
		}
		return control.Response{
			Code:    code.String(),
			Command: "link connect " + code.String(),
			Expires: until,
		}

	case control.OpReply:
		if err := d.SubmitReplyCode(ctx, req.Arg); err != nil {
			return control.Response{Error: err.Error()}
		}
		return control.Response{Message: "hole-punching toward the peer"}

	case control.OpPeers:
		return control.Response{Peers: control.DescribePeers(d.app.peers.List())}

	case control.OpForget:
		removed, err := d.app.peers.Forget(req.Arg)
		if err != nil {
			return control.Response{Error: err.Error()}
		}
		if !removed {
			return control.Response{Error: fmt.Sprintf("no paired device named %q", req.Arg)}
		}
		return control.Response{Message: "forgot " + req.Arg}

	case control.OpRename:
		oldName, newName, ok := strings.Cut(req.Arg, " ")
		if !ok {
			return control.Response{Error: "rename needs an old and a new name"}
		}
		got, err := d.app.peers.Rename(oldName, newName)
		if err != nil {
			return control.Response{Error: err.Error()}
		}
		return control.Response{Message: oldName + " is now " + got}
	}
	return control.Response{Error: fmt.Sprintf("unknown operation %q", req.Op)}
}

func (d *Daemon) status() *control.Status {
	d.mu.Lock()
	peer := d.peer
	until := d.pairingUntil
	if d.code == nil || time.Now().After(until) {
		until = time.Time{}
	}
	d.mu.Unlock()

	return &control.Status{
		Starting:     !d.Ready(),
		Device:       d.app.Name(),
		Fingerprint:  d.app.Fingerprint(),
		Addrs:        DescribeEndpoints(d.Endpoints()),
		Offering:     Offered(d.policy),
		Peer:         peer,
		Paired:       d.app.PeerNames(),
		PairingUntil: until,
		Since:        d.since,
		Uptime:       time.Since(d.since).Truncate(time.Second).String(),
	}
}

// Package control is the private channel between the link command line and a
// running link service.
//
// A service has no terminal, so it cannot show a pairing code or take a reply
// code. The command line asks it to, over a socket only the local machine can
// reach. Being able to open that socket is itself the proof of authority:
// nothing on the network can pair a new device, only someone already at the
// keyboard.
package control

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"time"
)

// Request is a command sent to the service.
type Request struct {
	// Token authorises the request; see the platform transport files.
	Token string `json:"token,omitempty"`
	// Op is the operation name.
	Op string `json:"op"`
	// Arg carries an operand, such as a reply code.
	Arg string `json:"arg,omitempty"`
}

// Operations understood by the service.
const (
	// OpStatus reports what the service is doing.
	OpStatus = "status"
	// OpPair starts a pairing window and returns a code.
	OpPair = "pair"
	// OpReply submits a peer's reply code for hole punching.
	OpReply = "reply"
	// OpForget removes a paired device.
	OpForget = "forget"
	// OpRename renames a paired device.
	OpRename = "rename"
	// OpPeers lists paired devices.
	OpPeers = "peers"
)

// Response is the service's answer.
type Response struct {
	// Error is set when the operation failed.
	Error string `json:"error,omitempty"`
	// Status is filled for OpStatus.
	Status *Status `json:"status,omitempty"`
	// Code is the pairing code, for OpPair.
	Code string `json:"code,omitempty"`
	// Command is the full command to run on the other device.
	Command string `json:"command,omitempty"`
	// Expires says when a pairing code stops working.
	Expires time.Time `json:"expires,omitempty"`
	// Message is a human-readable result.
	Message string `json:"message,omitempty"`
	// Peers is filled for OpPeers.
	Peers []PeerInfo `json:"peers,omitempty"`
}

// PeerInfo describes one paired device.
type PeerInfo struct {
	Name        string    `json:"name"`
	Fingerprint string    `json:"fingerprint"`
	Address     string    `json:"address"`
	LastSeen    time.Time `json:"last_seen"`
}

// Describable is the part of a stored peer this package renders, so the
// service and the command line build the same list with the same code.
type Describable interface {
	DisplayName() string
	Fingerprint() string
	FirstAddress() string
	Seen() time.Time
}

// DescribePeers renders stored peers for display.
func DescribePeers[T Describable](peers []T) []PeerInfo {
	out := make([]PeerInfo, 0, len(peers))
	for _, p := range peers {
		out = append(out, PeerInfo{
			Name:        p.DisplayName(),
			Fingerprint: p.Fingerprint(),
			Address:     p.FirstAddress(),
			LastSeen:    p.Seen(),
		})
	}
	return out
}

// Err returns the response as an error, or nil.
func (r *Response) Err() error {
	if r.Error == "" {
		return nil
	}
	return fmt.Errorf("%s", r.Error)
}

// Status describes a running service.
type Status struct {
	// Starting is true while the service is still finding its addresses.
	Starting bool `json:"starting,omitempty"`
	// Device is this machine's name and fingerprint.
	Device      string `json:"device"`
	Fingerprint string `json:"fingerprint"`
	// Addrs is where the service is reachable.
	Addrs string `json:"addrs"`
	// Offering lists the enabled services.
	Offering []string `json:"offering"`
	// Peer is the currently connected device, if any.
	Peer string `json:"peer,omitempty"`
	// Paired lists remembered device names.
	Paired []string `json:"paired"`
	// PairingUntil is set while a pairing code is live.
	PairingUntil time.Time `json:"pairing_until,omitempty"`
	// Since is when the service started.
	Since time.Time `json:"since"`
	// Uptime is a rendered duration, for display.
	Uptime string `json:"uptime"`
}

// Handler performs an operation on behalf of the command line.
type Handler interface {
	Handle(ctx context.Context, req Request) Response
}

// requestTimeout bounds one control exchange. Pairing has to gather endpoints
// from the router, which can take a few seconds.
const requestTimeout = 30 * time.Second

// maxMessage bounds a control message.
const maxMessage = 64 << 10

// Serve accepts control connections until ctx ends.
func Serve(ctx context.Context, ln net.Listener, token string, h Handler) error {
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
		go handleConn(ctx, conn, token, h)
	}
}

func handleConn(ctx context.Context, conn net.Conn, token string, h Handler) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(requestTimeout))

	var req Request
	if err := readJSON(conn, &req); err != nil {
		return
	}
	// A token is only required by transports that cannot restrict access by
	// filesystem permissions alone.
	if token != "" && req.Token != token {
		_ = writeJSON(conn, Response{Error: "not authorised"})
		return
	}

	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	resp := h.Handle(ctx, req)
	_ = writeJSON(conn, resp)
}

// Client talks to a running service.
type Client struct {
	dial  func(ctx context.Context) (net.Conn, error)
	token string
}

// Do sends one request and returns the response.
func (c *Client) Do(ctx context.Context, req Request) (*Response, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	req.Token = c.token
	if err := writeJSON(conn, req); err != nil {
		return nil, err
	}
	var resp Response
	if err := readJSON(conn, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// --- framing ----------------------------------------------------------------

func writeJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxMessage {
		return fmt.Errorf("control message too large")
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

func readJSON(r io.Reader, v any) error {
	br := bufio.NewReaderSize(io.LimitReader(r, maxMessage), 4096)
	line, err := br.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return err
	}
	return json.Unmarshal(line, v)
}

// ErrNotRunning means no link service answered.
var ErrNotRunning = fmt.Errorf("no link service is running (start it with: link service start)")

// Package proto defines the stream types and wire framing used over the
// authenticated QUIC connection established by package transport.
//
// Every stream begins with a single byte identifying its Kind, followed by a
// kind-specific header. Streams are cheap in QUIC, so each logical activity
// (a shell, a file, one forwarded TCP connection) gets its own stream and
// they all run concurrently without head-of-line blocking between them.
package proto

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

// Kind identifies what a stream carries. It is the first byte of every stream.
type Kind byte

const (
	// KindShell is an interactive PTY session, framed (see frame.go).
	KindShell Kind = 0x01
	// KindPush transfers a file or directory to the peer.
	KindPush Kind = 0x02
	// KindPull requests a file or directory from the peer.
	KindPull Kind = 0x03
	// KindForward carries one forwarded TCP connection to a target.
	KindForward Kind = 0x04
	// KindReverse asks the peer to start listening for a reverse forward.
	KindReverse Kind = 0x05
	// KindControl is the session control stream (liveness, close handshake).
	KindControl Kind = 0x06
)

func (k Kind) String() string {
	switch k {
	case KindShell:
		return "shell"
	case KindPush:
		return "push"
	case KindPull:
		return "pull"
	case KindForward:
		return "forward"
	case KindReverse:
		return "reverse"
	case KindControl:
		return "control"
	}
	return fmt.Sprintf("unknown(%d)", byte(k))
}

// maxMessage bounds header sizes so a malicious peer cannot force a huge
// allocation.
const maxMessage = 1 << 20

// WriteMessage writes a length-prefixed JSON message.
func WriteMessage(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxMessage {
		return fmt.Errorf("message too large: %d bytes", len(b))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// ReadMessage reads a length-prefixed JSON message into v.
func ReadMessage(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxMessage {
		return fmt.Errorf("message too large: %d bytes", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// --- stream headers ---------------------------------------------------------

// ShellRequest opens an interactive shell on the peer.
type ShellRequest struct {
	Term string `json:"term"`
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

// TransferHeader introduces a transfer. Root is the name the receiver should
// use, and Dir says whether what follows is a directory tree rather than a
// single file.
type TransferHeader struct {
	Root string `json:"root"`
	Dir  bool   `json:"dir"`
	// Dest is the directory on the receiver to place Root in. The sender
	// chooses it, so pushing is symmetric with pulling: whoever runs the
	// command says where the result goes.
	//
	// Entry paths within the transfer are still confined beneath it, so a
	// hostile sender cannot walk out with "..".
	Dest string `json:"dest"`

	// Ask lists the entry paths the sender wants checked for conflicts
	// before anything is written. It is set when a person is at the
	// keyboard to answer; otherwise the receiver just avoids collisions by
	// picking a free name.
	//
	// Answering has to happen here rather than at the receiver, because a
	// push is driven from the other machine and that is where the person
	// is.
	Ask []string `json:"ask,omitempty"`
}

// Decisions tells the receiver what to do about the paths it reported as
// already existing. Anything not named is written to a free name, and
// anything the sender decided to skip is simply never sent.
type Decisions struct {
	Overwrite []string `json:"overwrite,omitempty"`
}

// EntryHeader introduces one item within a transfer.
//
// Entries are streamed rather than announced up front in a manifest, so a
// large tree starts moving immediately and needs no memory proportional to
// its size.
type EntryHeader struct {
	// Path is relative to the transfer root, always with forward slashes.
	// The receiver treats it as untrusted and confines it to the download
	// directory.
	Path string `json:"path"`
	Mode uint32 `json:"mode"`
	Size int64  `json:"size"`
	Dir  bool   `json:"dir"`
	// End marks the end of the stream; no fields other than End are set.
	End bool `json:"end,omitempty"`
}

// PullRequest asks the peer for a file or directory by path.
type PullRequest struct {
	Path string `json:"path"`
}

// Reply is a generic accept/reject answer sent before a transfer body.
type Reply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Existing answers TransferHeader.Ask: which of those paths are
	// already there.
	Existing []string `json:"existing,omitempty"`
}

// Err returns the reply as an error, or nil when OK.
func (r Reply) Err() error {
	if r.OK {
		return nil
	}
	if r.Error == "" {
		return fmt.Errorf("peer rejected the request")
	}
	return fmt.Errorf("%s", r.Error)
}

// ForwardHeader names the TCP target the receiving side should dial.
type ForwardHeader struct {
	Host string `json:"host"`
	Port uint16 `json:"port"`
}

// Addr renders the header as a dialable address.
func (f ForwardHeader) Addr() string {
	return fmt.Sprintf("%s:%d", f.Host, f.Port)
}

// ReverseRequest asks the peer to listen on ListenPort and tunnel every
// accepted connection back, to be dialed at Target on our side.
type ReverseRequest struct {
	ListenPort uint16        `json:"listen_port"`
	Target     ForwardHeader `json:"target"`
}
